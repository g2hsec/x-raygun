# Architecture and development

This chapter is for people who want to change the code or add features. It covers the architecture, where the code is, how to run the tests, and which files to update together. To add assessment items or plugins, see [Adding items and plugins](extending.md).

## Development environment

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python -m venv .venv
. .venv/bin/activate                  # Windows PowerShell: Set-ExecutionPolicy -Scope Process Bypass; .\.venv\Scripts\Activate.ps1
pip install -e '.[apk,hooks,dev]'
xraygun serve --demo android          # simulation without a device, http://127.0.0.1:8765
```

You need Python 3.10 or later. Install mitmproxy in a separate environment with Python 3.12 or later ([Installation](install.md)).

## Architecture

One engine holds all state, and the screens and commands display it. Wherever you change a verdict, the web dashboard, the terminal UI (TUI) and the command line show the same result.

```text
  checklists/*.yaml   checks/*.py       hooks/builtin/*.js   mitmdump, Burp, Caido
        |                 |                     |                     |
        v                 v                     v                     v
  +----------------------------+     +----------------------------------------+
  | Engine                     |<--->| HookService    FlowService             |
  |  state, schedule, verdicts |     | StoreService   DumpService             |
  +-------------+--------------+     +----------------------------------------+
                |
      +---------+----------+
      v                    v
  REST + WebSocket     InProcessClient
  (serve, start)       (start)
      |                    |
      v                    v
  web, TUI, CLI        TUI
```

| Part | What it does |
|---|---|
| Engine | Schedules and runs checks and combines their results into a verdict per item. Watches the device connection and the input files, and saves state to `.xraygun/state.json` |
| Hook service | Attaches to the app with Frida, applies scripts and receives observations |
| Traffic service | Receives and stores requests from proxies and files, and works out whether the app sent them |
| Store service | Reads the files and databases the app stored, turns them into tables and looks for changed values |
| Dump service | Runs dumps started from a screen |

Commands fall into four groups by how they run.

| How it runs | Commands |
|---|---|
| Runs the server | `serve`, `start` (server and TUI in one process) |
| Connects to a running server | `tui`, `watch`, `status`, `vulns`, `vuln`, `store`, `manual`, `set`, `note`, `run`, `report` |
| Runs without a server | `init`, `pull`, `doctor`, `devices`, `items`, `checks`, `checklists`, `standards`, `proxy`, `ca`, `dump`, `ssh` |
| Both | `hooks`, `flows`, `values` |

The [design document](../../SPEC.md) describes the data model, the API and the verdict rules in detail, and the [hooks document](../../HOOKS.md) describes the conventions for hook scripts. Both are in Korean.

## Where the code is

File names in `tests/` are listed without the leading `test_` and the trailing `.py`.

| Part | Code | Tests |
|---|---|---|
| Engine and verdicts | `xraygun/engine.py`, `xraygun/models.py` | `core_engine`, `verdict_fixes_restart`, `stored_traffic` |
| Settings and checklist | `xraygun/config.py`, `xraygun/checklist.py`, `xraygun/checklists/` | `core_config`, `checklist_patterns`, `checklist_b_patterns` |
| Check plugins | `xraygun/checks/` | `android_checks`, `ios_checks`, `hook_checks`, `flow_checks` |
| Rules that mark stored and logged values as vulnerable | `xraygun/checks/adb.py`, `xraygun/checks/android_storage.py`, and `_prelude.js`, `logging_android.js`, `logging_ios.js` in `xraygun/hooks/builtin/` | `fp_storage`, `fp_screens`, `fp_source`, `fp_hooks`, `sql_secret_parity` |
| Hooks | `xraygun/hooks/` | `hooks_*`, `builtin_scripts_android`, `builtin_scripts_ios` |
| Traffic | `xraygun/flows/`, `xraygun/proxy_addon.py`, `contrib/` | `flows_*`, `proxy_addon`, `contrib_burp`, `contrib_caido`, `contrib_pycodecs` |
| Connected devices, device proxy and CA | `xraygun/devices.py`, `xraygun/deviceproxy.py`, `xraygun/deviceproxy_ios.py` | `devices`, `deviceproxy`, `deviceproxy_ios` |
| Stores | `xraygun/stores/`, `xraygun/known.py` | `stores_*`, `marks`, `known` |
| Access to jailbroken iPhones and iOS stores | `xraygun/ssh_*.py`, `xraygun/askpass.py`, `xraygun/cli_ssh.py`, `xraygun/stores/ios_source.py`, `xraygun/checks/ios_storage.py` | `ssh_*`, `stores_ios_ssh`, `ios_storage` |
| Dumps | `xraygun/dump/` | `dump`, `dump_service` |
| Descriptions, evidence, exposed values, manual checklist | `xraygun/knowledge/`, `xraygun/findings.py`, `xraygun/exposure.py` | `knowledge`, `findings`, `exposure`, `manual_list` |
| Server API and report | `xraygun/server.py`, `xraygun/report.py` | `core_server`, `api_views`, `core_report` |
| Web dashboard | `xraygun/web/` (one `js/tabs/*.js` and `css/*.css` per tab) | `web_*` |
| TUI | `xraygun/tui/` (one `views/*.py` per tab) | `tui`, `tui_*` |
| Command line | `xraygun/cli.py`, `xraygun/cli_*.py` | `cli`, `cli_views`, `cli_values` |

## Tests

The tests use the simulation and fake tools instead of real devices. While they run, the folders that contain `adb` and the iOS tools are removed from `PATH`, so that a phone plugged into your PC is not read. A folder that also contains `sh` or `python3`, such as `/usr/bin` on Linux, cannot be removed. If `adb` is in such a folder, unplug the phone before you run the tests.

### Run the tests

```bash
pytest -q -p no:cacheprovider                              # all tests
pytest -q -p no:cacheprovider tests/test_core_engine.py    # one file
pytest -q -p no:cacheprovider -rs                          # also show why tests were skipped
ruff check xraygun scripts tests                           # static analysis (if ruff is installed)
```

A test whose tool is missing is skipped, not failed. If you changed one of these parts, install the tool and run its tests.

| Part you changed | What you need |
|---|---|
| Web dashboard | Chrome or Edge, Node |
| mitmproxy addon, `.mitm` import | Set the environment variable `XRAYGUN_MITM_PYTHON` to a Python that has mitmproxy installed |
| Hooks | The `frida` package. Set `XRAYGUN_SKIP_REAL_FRIDA=1` to leave out the tests that inject code into local processes |
| Burp extension | JDK 21, Gradle 8 and access to Maven Central. If the tests are skipped because of rate limiting (HTTP 429), run them again later |
| Caido plugin | Node 20.6 or later |

You can build the extensions separately. Run all of these commands from the top folder of the repository.

```bash
python -m xraygun.proxy_addon --selftest             # addon self-test. Use the Python of the environment with mitmproxy
gradle -p contrib/burp-xraygun-forwarder test jar    # Burp extension. Output goes to build/libs/ in the extension folder
node contrib/caido-xraygun-forwarder/build.mjs       # Caido plugin. Output goes to dist/ in the plugin folder
python contrib/tools/gen_pycodecs.py --check         # check that the character set data of both extensions is current. Run it on Linux
```

The character set data depends on the exact Python version and the operating system. On Windows the check reports `갱신 필요` (Update needed) even when the files are unchanged, so do not regenerate the data on Windows.

### Known failures

Run the full test suite once before you change the code, then compare to see whether anything new fails.

| Operating system | Cause | Tests |
|---|---|---|
| Windows | Cannot run fake tools written as shell scripts, or scripts meant for the device | `ios_checks`, `android_checks`, `deviceproxy`, `adb_demo`, `cli` |
| Windows | Different path separators and home folder notation | `p12_cli`, `core_config`, `cli` |
| Windows | No permission to create symbolic links | `core_server`, `hooks_protocol` |
| Windows | Files have CRLF line endings | `ios_checks`, `packaging`, `hooks_scripts`, `flows_store` |
| Windows | Cause unknown | Some tests in `proxy_addon`, `core_network` and `cli` |
| Windows, Linux | Behavior and character set data differ between Node and Python versions. On Windows, CRLF line endings are also a cause | `contrib_caido`, `contrib_pycodecs` |
| Linux | A file cache test fails | `core_source_grep` |
| Linux | An input file watch test fails intermittently | `core_engine` |

### Things to watch for

- Run the tests on Linux as well as on Windows. On Windows, some tests stop early on a path difference, so the rest of the test is never checked. If you copy the repository to WSL, convert the text files to LF line endings.
- On Windows, `hooks_service` and `p12_cli` take a long time, so run the files separately. Do not set `PYTHONIOENCODING`, because the checklist validation test then fails.
- When you run tests in several processes at once, tests that depend on waiting times can fail intermittently. Run a failed test on its own to confirm.
- With a long temporary folder path, more of the `pull` tests fail on Windows.
- When you write a test that starts a server, use a port other than 8765.

## What to update together

| What you changed | What to update with it |
|---|---|
| Checklist parts, `xraygun/checklists/parts/*.yaml` | Run the merge, validation and document commands below |
| Added an assessment item or a store | The item descriptions (`items/`) and guidance (`manual_stores.yaml`, `tools.yaml`) in `xraygun/knowledge/`, and the store list in `xraygun/stores/classify.py` |
| Criteria that affect pass verdicts | Increase `RULES_VERSION` in `xraygun/checks/base.py` by 1. Results from the old criteria stop counting toward a pass until they are checked again. Also update the [design document](../../SPEC.md) and [Verdict rules](verdicts.md) |
| Rules for stored and logged values | Change Python and JavaScript together. The shared data is in `tests/fixtures/sql_secrets.yaml` |
| Built-in hook scripts | Check them with `xraygun hooks lint --demo --builtin`, and update the list in [section 17 of the hooks document](../../HOOKS.md#17-내장-스크립트-카탈로그와-태그) |
| Korean names of hook scripts or tags | `xraygun/tui/names.py` and `xraygun/web/js/names.js` |
| Event format of the addon, or how it handles `mask_mode` | The matching code in the Burp extension and the Caido plugin, and the Burp reference data (`gradle test "-Dxraygun.updateGolden=true"` in the Burp extension folder) |
| Report sections | `SECTIONS` in `xraygun/report.py` and `xraygun/web/js/tabs/report.js` |
| Screen layout | The images in `docs/screenshots/`. The header comment of each file in `scripts/screenshots/` explains how to create them |
| iOS simulation app | `python xraygun/demo/ios/_make_fixtures.py` |
| Names of commands, options or screens | Edit `docs/guide/ko` and `docs/guide/en` together, and run `tests/test_docs.py` |

Run these commands after you change the checklist. `docs/CHECKLIST.md` is generated, so do not edit it by hand.

```bash
python scripts/merge_checklist.py
python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml
python scripts/export_checklist.py
```

## Development rules

- Text on screens and in reports is Korean and ends in noun form. Verdict text follows the pattern `<관찰 사실> → <영향/판단>` (observed fact → impact or judgment). `tests/test_core_tone.py` only looks for polite sentence endings, emoji, tildes and arrows other than `→`, so check the rest yourself.
- Write raw values into the evidence, and show the raw data warning wherever a screen, command or report displays values. Verdicts and tags must be the same whatever `traffic.mask_mode` is.
- Do not add more rules that guess sensitive values from names. The tester handles missed values with `민감 표시` (Sensitive mark). Measure detection with data made by people who do not know the rules.
- Built-in hook scripts that are applied automatically (`mode: observe`) must only observe and must not change how the app behaves. Write scripts that change behavior, such as protection bypasses, with `mode: technique`. They run only when someone applies them, and the verdicts of related items are put on hold while they are applied.
- Do not use inline scripts, inline styles or external addresses in the web dashboard. Never parse strings from the app as HTML, and keep the CSS of a tab inside that tab.
- Use color in the dashboard only for vulnerable results (red), the current selection (blue) and exposed values (yellow).
- Put only made-up values in test data and the simulation. Do not commit customer apps (APK, IPA), evidence, `xraygun.yaml` or tokens. `.gitignore` has default rules for these.
- Use these names: `x-raygun` for the product, `xraygun` for the command and the package, `XRAYGUN_*` for environment variables, `// @xraygun` for script headers and `xr.*` for script helpers.
- Labels such as `P12`, `B25` and `§4.7` in the design document and in comments refer to notes that are not in the repository. You can ignore them when you read the code.

## Checks on physical devices

The automated tests do not use real devices. [Security and limits](security.md#tested-environments) lists what has been confirmed, and [section 20 of the hooks document](../../HOOKS.md#20-실기기-수용-점검-절차) describes how to check on a device. The following have not been confirmed yet.

- Traffic and the output of `xraygun ca check` with the CA installed in the Android user store
- Change detection in the stores and the `후킹` (Hooks) and `트래픽` (Traffic) tabs while someone operates the app, and dumps started and stopped from a screen
- Verdicts that continue from stored traffic after a server restart
- The paths and commands in the `[수동]` (Manual) guidance
- Sending traffic with the extensions loaded in real Burp Suite and Caido
- All hooks, proxy setup and dumps on iOS
- SSH access to a jailbroken iPhone and reading its stores, and comparing the trust store check with the certificate trust settings on the device
- Identifying traffic from the SDK sandbox of Android 13 and later
- Servers and proxies connected over IPv6 only
- The state of the app when you stop the tool or unplug USB while the app is being started for hooking (spawn)

If a device or a tool prints a format you have not seen before, remove customer information from the raw output and add it to the simulation data and the tests.

## Features left out of scope

HTTP replay and fuzzing, Frida Gadget injection and a built-in list of tracking domains were left out on purpose. [Security and limits](security.md#features-that-are-not-provided) gives the reasons.

The Burp extension and the Caido plugin cannot send the source port of the device (`client.port`) or the proxy mode (`client.mode`), because the extension APIs of the two programs do not provide them.
